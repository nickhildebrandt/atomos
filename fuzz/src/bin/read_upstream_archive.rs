// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-DEP-289. Technique: fuzz. Oracle: invariant.
//!
//! An upstream's archive as the upstream watch reads it (§7: every parser
//! boundary; C-FUZZ-2, its outermost reader of a download; roadmap
//! M24.101): `atomos_watch::archive::read`, a crate's `.crate` -- gzip,
//! the tar under it, every file below the crate's one directory -- and a
//! Git revision's archive, a tar of files from the root, each member's
//! kind, name and bytes, within the watch's bounds. The bytes come from
//! crates.io, or a forge's repository through `git archive`.
//!
//! The reader answers or refuses, never panics, and stops; it reads the
//! same files each time. A seed is a crate as Cargo packs one, a
//! revision's archive with `git archive`'s comment, and what is refused:
//! a symbolic link out of the tree, a name that climbs out, a global
//! header's `path`.
//!
//! Checksums: the SHA-256 crates.io's index names for a `.crate`, which
//! the watch holds the download to before it reads it, past which the
//! fuzzer's bytes go to the reader behind it called directly, `read`; and
//! the checksum of every tar header with the CRC32 and the length that end
//! a gzip member, recomputed by `framed`, which takes the input as a tar,
//! sums each header's checksum anew and wraps it in gzip with the CRC32 and
//! length its form carries, so that the reader reaches the members past
//! them. The input as it came is read too, unchanged, both ways.

use atomos_fuzz::framing;
use atomos_watch::archive::{Packing, read};

/// The crate's packing the target reads a `.crate` in.
const CRATE: Packing<'static> = Packing::Crate { top: "lib-1.0.0" };

/// `archive` read in `packing` twice, to the same.
fn read_twice(archive: &[u8], packing: Packing<'_>) {
    let first = read(archive, packing);
    let again = read(archive, packing);
    assert_eq!(first.ok(), again.ok(), "the same files each time");
}

/// The input as it came, as a `.crate` and as a revision's archive; then
/// its rest framed as its first byte asks: a revision's tar where it is
/// even, a `.crate`'s gzip where it is odd.
fn exercise(data: &[u8]) {
    read_twice(data, CRATE);
    read_twice(data, Packing::Tree);
    if let Some((choice, tar)) = data.split_first() {
        if choice % 2 == 0 {
            read_twice(&framed(tar, false), Packing::Tree);
        } else {
            read_twice(&framed(tar, true), CRATE);
        }
    }
}

/// `tar` with each header's checksum summed anew, wrapped, where `gzip`,
/// in a gzip member with its CRC32 and length (`atomos_fuzz::framing`).
fn framed(tar: &[u8], gzip: bool) -> Vec<u8> {
    let tar = framing::resummed(tar);
    if gzip { framing::gzipped(&tar) } else { tar }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
