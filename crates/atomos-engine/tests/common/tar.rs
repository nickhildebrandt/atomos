// SPDX-License-Identifier: Apache-2.0

//! A release's tar as a test writes one by hand, header by header, for the
//! forms the workspace's tar writer does not write -- a global header, a
//! type no writer writes, a name a header field cannot hold -- and the gzip
//! a forge serves it in.

use std::io::Write as _;

/// The time of a member a test's release holds: its commit's, as `git
/// archive` gives it.
pub(crate) const TIME: u64 = 0o15_030_000_000;

/// A ustar header block for `name`, of the type `flag`, `size` bytes,
/// `mode`, the link's target `link` and the time `mtime`, owned by root as
/// `git archive` writes it: `name` and `link` cut to their fields' hundred
/// bytes, as a header that a pax record or a GNU long name stands before
/// holds them.
pub(crate) fn ustar_block(
    name: &[u8],
    flag: u8,
    size: u64,
    mode: u32,
    link: &[u8],
    mtime: u64,
) -> Vec<u8> {
    let mut block = vec![0u8; 512];
    let name = &name[..name.len().min(100)];
    let link = &link[..link.len().min(100)];
    block[..name.len()].copy_from_slice(name);
    block[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
    block[108..116].copy_from_slice(b"0000000\0");
    block[116..124].copy_from_slice(b"0000000\0");
    block[124..136].copy_from_slice(format!("{size:011o}\0").as_bytes());
    block[136..148].copy_from_slice(format!("{mtime:011o}\0").as_bytes());
    block[156] = flag;
    block[157..157 + link.len()].copy_from_slice(link);
    block[257..265].copy_from_slice(b"ustar\x0000");
    block[148..156].fill(b' ');
    let sum: u32 = block.iter().map(|byte| u32::from(*byte)).sum();
    block[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    block
}

/// `data` padded to whole blocks of 512 bytes, as a member's data is.
pub(crate) fn padded(data: &[u8]) -> Vec<u8> {
    let mut out = data.to_vec();
    out.resize(data.len().next_multiple_of(512), 0);
    out
}

/// `bytes` compressed by gzip, as a forge serves its archive, by the one
/// encoder (C-TECHNOLOGIES-1).
pub(crate) fn gzipped(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = atomos_archive_encoder::Encoder::new(
        atomos_archive_encoder::Encoding::Gzip(atomos_archive_methods::Gzip(1)),
        Vec::new(),
    )
    .expect("an encoder");
    encoder.write_all(bytes).expect("written");
    encoder.finish().expect("compressed")
}
