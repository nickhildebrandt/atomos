// SPDX-License-Identifier: Apache-2.0

//! squashfs 4.0: the read-only filesystem the whole root travels in.
//!
//! The image holds the complete Debian root filesystem, compressed. It lies
//! on a slot of its own, read through dm-verity, and is mounted read-only
//! with a tmpfs overlay on top (decision 0061). So the running system is
//! stateless and the image is replaceable — which is the property the rest of
//! atomos is built on.
//!
//! **We write it ourselves** ([decision 0005]), and the reason is a narrowness
//! rather than an ambition: we do not need a general squashfs writer. We need
//! one that writes the kind of tree atomos produces — one block size, one
//! compressor, no device nodes (the rootless build sandbox cannot create
//! them), written once and never modified. A general-purpose library carries
//! the cases we will never hit, and the defects that live in them.
//!
//! ## What is deliberately not implemented
//!
//! Writing only — [`metadata::read`] reads one metadata block back, for
//! the tests that check what was written, and is no reader of images — squashfs
//! 4.0 little-endian, one block size, one compressor family. No device nodes, no sockets or FIFOs, no append, no modification of
//! an existing image, no legacy versions. Anything outside that is refused
//! with a message rather than half-supported.
//!
//! ## How it is proven
//!
//! By round trip, not by inspection: unpacking the image must reproduce the
//! source tree byte for byte and attribute for attribute. That is the property
//! `backhand` failed in [measurement 0001], and it is the reason this module
//! exists at all.
//!
//! [decision 0005]: ../../../../docs/decisions/0005-own-squashfs-writer.md
//! [measurement 0001]: ../../../../docs/measurements/0001-squashfs-backhand-vs-mksquashfs.md

mod directory;
mod inode;
pub mod metadata;

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
use atomos_archive_encoder::{zstd_frame, zstd_version};

pub use directory::Unnameable;
pub use tables::{Attribute, Undescribable};
pub use write::{BLOCK_SIZE, Content, Error, Node, Tree, write};
mod tables;
mod write;

/// A block the compressor could not compress.
#[derive(Debug, thiserror::Error)]
#[error("{why}")]
pub struct Uncompressed {
    /// What the compressor said.
    pub why: std::io::Error,
}

/// A block that could not be decompressed within its limit.
#[derive(Debug, thiserror::Error)]
pub enum Undecompressed {
    /// The decompressor refused the data: its refusal, and the library's
    /// word beneath it.
    #[error(transparent)]
    Refused {
        /// What the decompressor said.
        why: atomos_archive_decoder::Error,
    },
    /// The data decompresses to more than it may.
    #[error("decompresses to more than {limit} bytes")]
    Overlong {
        /// The most it may be.
        limit: usize,
    },
}

/// Something that compresses a block.
///
/// A seam because it makes the writer testable without compressing anything.
/// It is not a configuration
/// point — there is no field anywhere that selects a compressor, and the
/// differential test against `mksquashfs` ([decision 0005]) runs with the one
/// that ships.
///
/// `Sync`, because blocks are compressed on every core
/// ([measurement 0004]). A compressor that could not be shared would be one
/// that could only be used on one core, which is what that measurement says to
/// stop doing.
///
/// [decision 0005]: ../../../../docs/decisions/0005-own-squashfs-writer.md
/// [measurement 0004]: ../../../../docs/measurements/0004-squashfs-writer-against-mksquashfs.md
pub trait Compressor: Sync {
    /// Compress one block.
    ///
    /// # Errors
    ///
    /// [`Uncompressed`], with whatever the underlying compressor reports.
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, Uncompressed>;

    /// The identifier squashfs records in its superblock: 1 gzip, 2 lzma,
    /// 3 lzo, 4 xz, 5 lz4, 6 zstd.
    fn id(&self) -> u16;
}

/// Something that reverses a [`Compressor`].
///
/// Only the round-trip test and the fuzz target need this — nothing on a build
/// path reads an image back. It carries a limit because it is reached by
/// arbitrary bytes: a block can claim to decompress to more than exists, and
/// an unbounded decoder would answer that by allocating until the machine
/// stops.
pub trait Decompressor {
    /// Decompress, refusing to produce more than `limit` bytes.
    ///
    /// # Errors
    ///
    /// [`Undecompressed`]: whatever the underlying decompressor reports, or
    /// that the limit was reached.
    fn decompress(&self, data: &[u8], limit: usize) -> Result<Vec<u8>, Undecompressed>;
}

/// zstd, which is what ships.
///
/// Level 15: this is mounted and read block by block for the life of the
/// system, and past 15 the returns on an already-compressed Debian tree are
/// small while the cost is paid on every build; the measurement that says so
/// is the one `mksquashfs` was run at. (It lies on its slot, not in the
/// initramfs; the initramfs is not compressed at all --
/// [measurement 0007](../../../../docs/measurements/0007-the-initramfs-compressor.md).)
///
/// **Compressed in one call, with the size known.** That is not a detail. A
/// streaming compressor does not know how much is coming, so it writes the
/// level's default window into the frame header — four megabytes at level 15.
/// The kernel's squashfs decompressor works from a workspace sized for one
/// block, refuses a frame asking for more, and reports it as a failed
/// allocation; `unsquashfs`, which allocates as it goes, reads the same image
/// perfectly. So an image can pass every test on the build machine and be
/// unmountable on the machine it was built for. Telling the compressor the
/// size shrinks the declared window to fit the data
/// ([measurement 0003](../../../../docs/measurements/0003-unprivileged-boot-harness.md)).
#[derive(Debug)]
pub struct Zstd {
    level: i32,
}

impl Default for Zstd {
    fn default() -> Self {
        Self::at(15)
    }
}

impl Zstd {
    /// The compressor at `level`: the build's is the default's, level 15;
    /// another is what a cache keyed by its description must tell apart.
    #[must_use]
    pub const fn at(level: i32) -> Self {
        Self { level }
    }
}

/// What this compressor is, precisely enough that two compressors with the
/// same description turn the same bytes into the same bytes: the library's
/// own version, and the level. A cache of compressed blocks keys on it, so
/// that a block compressed by another libzstd is never mixed into an image
/// this one would have written differently (§13).
impl std::fmt::Display for Zstd {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "zstd {} at level {}", zstd_version(), self.level)
    }
}

impl Compressor for Zstd {
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, Uncompressed> {
        zstd_frame(atomos_archive_methods::Zstd(self.level), data)
            .map_err(|why| Uncompressed { why })
    }

    fn id(&self) -> u16 {
        6
    }
}

impl Decompressor for Zstd {
    fn decompress(&self, data: &[u8], limit: usize) -> Result<Vec<u8>, Undecompressed> {
        // Refused at the byte past the limit by the one bounded decoder, so
        // that reaching it is told apart from a block exactly that long.
        let bounds = Bounds {
            expanded_bytes: u64::try_from(limit).unwrap_or(u64::MAX),
            memory_bytes: PRESET_MEMORY,
        };
        decode(atomos_archive_methods::Zstd::default(), data, bounds).map_err(|why| match why {
            atomos_archive_decoder::Error::Expanded { .. } => Undecompressed::Overlong { limit },
            why => Undecompressed::Refused { why },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Zstd;

    #[test]
    fn a_compressor_says_what_decides_its_bytes() {
        let said = Zstd::default().to_string();
        assert!(
            said.starts_with("zstd 1."),
            "the library's own version: {said}"
        );
        assert!(said.ends_with("at level 15"), "{said}");
        // Another level is another compressor, said so: other bytes.
        let other = Zstd::at(3).to_string();
        assert!(other.ends_with("at level 3"), "{other}");
        // Words of a small vocabulary in a scrambled order: what the
        // levels' searches for matches find differently.
        let words = [
            "ldconfig ",
            "cache ",
            "the ",
            "image ",
            "tree ",
            "of ",
            "a ",
        ];
        let block: Vec<u8> = (0..12_000_u32)
            .map(|at| usize::try_from(at.wrapping_mul(2_654_435_761) >> 29).expect("below 8"))
            .flat_map(|at| words[at % words.len()].bytes())
            .take(65_536)
            .collect();
        let compress = |zstd: &Zstd| super::Compressor::compress(zstd, &block).expect("compressed");
        assert_ne!(compress(&Zstd::at(1)), compress(&Zstd::default()));
    }
}
