// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `file-roller`: `src/fr-archive-libarchive.c`; ported to Rust, each compression
//! encoded by atomos's encoder crate and none decoded in the engine.
//!
//! The streams the engine writes: each compression at the four levels a
//! person chooses from (upstream's `compression-level` setting,
//! `src/fr-archive-libarchive.c`'s `_archive_write_set_format`), encoded
//! by `atomos-archive-encoder`.
//!
//! The engine decodes nothing (decision 0114 as amended 2026-12-20): its
//! archive reader does, in a process of its own. The engine depends on
//! `atomos-archive-encoder` for the compressions' encoders, a type of that
//! crate's own, and on no compression's crate, so that no compression's
//! decoder is a name it can reach.

use std::io::{self, Write};

use atomos_archive_encoder::{Encoder, Encoding};

use crate::format::Compression;

/// How hard a new archive is compressed: upstream's four levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Level {
    /// As fast as the method goes.
    VeryFast,
    /// Fast.
    Fast,
    /// The method's own default.
    #[default]
    Normal,
    /// As small as the method makes it.
    Maximum,
}

impl Level {
    /// The level of gzip, bzip2 and ZIP's deflate, 1 to 9.
    #[must_use]
    pub(crate) fn deflate(self) -> u32 {
        match self {
            Self::VeryFast => 1,
            Self::Fast => 3,
            Self::Normal => 6,
            Self::Maximum => 9,
        }
    }

    /// The preset of xz and lzma, 0 to 9.
    #[must_use]
    pub(crate) fn xz(self) -> u32 {
        match self {
            Self::VeryFast => 0,
            Self::Fast => 3,
            Self::Normal => 6,
            Self::Maximum => 9,
        }
    }

    /// The level of Zstandard, 1 to 19.
    #[must_use]
    pub(crate) fn zstd(self) -> i32 {
        match self {
            Self::VeryFast => 1,
            Self::Fast => 3,
            Self::Normal => 9,
            Self::Maximum => 19,
        }
    }
}

/// An encoder of `compression` at `level` into `writer`.
///
/// # Errors
///
/// What the encoder's library says where it cannot start.
pub(crate) fn encoder<W: Write>(
    compression: Compression,
    level: Level,
    writer: W,
) -> Result<Encoder<W>, io::Error> {
    let encoding = match compression {
        Compression::None => Encoding::Plain,
        Compression::Gzip => Encoding::Gzip(level.deflate()),
        Compression::Bzip2 => Encoding::Bzip2(level.deflate()),
        Compression::Xz => Encoding::Xz(level.xz()),
        Compression::Lzma => Encoding::Lzma(level.xz()),
        Compression::Zstd => Encoding::Zstd(level.zstd()),
    };
    Encoder::new(encoding, writer)
}

#[cfg(test)]
mod tests {
    use super::Level;

    #[test]
    fn each_level_names_each_method_s_own() {
        let levels = [Level::VeryFast, Level::Fast, Level::Normal, Level::Maximum];
        assert_eq!(levels.map(Level::deflate), [1, 3, 6, 9]);
        assert_eq!(levels.map(Level::xz), [0, 3, 6, 9]);
        assert_eq!(levels.map(Level::zstd), [1, 3, 9, 19]);
        assert_eq!(Level::default(), Level::Normal);
    }
}
