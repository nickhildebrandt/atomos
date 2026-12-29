// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The streams around an archive, decoded by the one bounded decoder of
//! atomos, `atomos-archive-decoder` -- each compression by its library,
//! Debian's zlib, libbz2, liblzma and libzstd (decisions 0039 and 0114) --
//! in the reader alone, which decodes what the engine must not (decision
//! 0114 as amended 2026-12-20).

use std::io::Read;

use atomos_archive_decoder::{Bounds, Decoder};
use atomos_archive_manager_model::format::Compression;
use atomos_archive_methods::{Bzip2, Gzip, Lzma, Plain, Xz, Zstd};

/// The memory a decoder may take: xz's and lzma's largest preset needs 65
/// MiB to decode, and a stream that asks for more than a gibibyte -- an xz
/// or lzma dictionary, a Zstandard window -- is refused rather than allowed
/// to take the reader's memory, which its limit of address space holds to a
/// gibibyte and a margin ([`crate::LIMITS`]); one that asks for nearly a
/// gibibyte may meet that limit first, and is refused as memory the
/// library could not take.
pub const DECODER_MEMORY: u64 = 1 << 30;

/// What the stream around an archive, or a file compressed alone, may
/// decode to here: no bound of the reader's own (the coordinator's ruling
/// of 2026-12-24 on roadmap M4.171). A Zstandard stream of 1 MiB can decode
/// to about 30 GB, and listing or testing it decodes all of that; what
/// holds the reader then is that it is confined, takes bounded memory
/// ([`DECODER_MEMORY`]), says its progress as it goes, and is ended by the
/// person's cancel. A bound of the ratio would refuse real archives as
/// well: an archive of an empty disk's image passes any ratio one would
/// pick today, so a bound for listing and testing, its ratio measured on
/// real archives, disk images among them, is roadmap M4.80's. Extracting,
/// the engine refuses what the destination cannot hold before a byte is
/// written, and holds a file of unsaid size to the room left, refused there
/// before the file system fills (REQ-SEC-24); it stops a stream that says
/// more than its header did (decision 0135 §6, the tar reader's bounds),
/// and a ZIP entry's data is held to the size its directory names.
pub const STREAMED: u64 = u64::MAX;

/// The decoded stream of `reader`, compressed as said, handing on at most
/// `expanded` bytes and refusing the byte past them. A gzip, bzip2 or xz
/// file of several members is read whole, as their programs read it. A
/// decoder that cannot start -- its library had no memory for it -- is a
/// stream whose first read fails, as a damaged one would.
pub fn decoder<'a>(compression: Compression, reader: impl Read + 'a, expanded: u64) -> Decoder<'a> {
    let bounds = Bounds {
        expanded_bytes: expanded,
        memory_bytes: DECODER_MEMORY,
    };
    match compression {
        Compression::None => Decoder::new(Plain, reader, bounds),
        Compression::Gzip => Decoder::new(Gzip::default(), reader, bounds),
        Compression::Bzip2 => Decoder::new(Bzip2::default(), reader, bounds),
        Compression::Xz => Decoder::new(Xz::default(), reader, bounds),
        Compression::Lzma => Decoder::new(Lzma::default(), reader, bounds),
        Compression::Zstd => Decoder::new(Zstd::default(), reader, bounds),
    }
}
