// SPDX-License-Identifier: Apache-2.0

//! The one name of each compression method and its settings: [`Plain`],
//! `Gzip`, `Zlib` and `Deflate` (the feature `deflate`), `Bzip2`
//! (`bzip2`), `Xz` and `Lzma` (`xz`), `Zstd` (`zstd`) and `Brotli`
//! (`brotli`).
//!
//! A program that knows the method of a stream names its type here, and
//! the type is all it names: `atomos-archive-encoder` writes a stream by
//! it, `atomos-archive-decoder` reads one by it, and each selects its
//! library by the type, so that a program links the library of the methods
//! it names and no other, whatever features the build unified (decision
//! 0039; the coordinator's ruling R1 of 2026-12-27). A method parsed at run
//! time -- a header, a configuration, a person's choice -- is the
//! encoder's `Encoding`, whose every variant is one of these types and
//! adds no name or setting of its own.
//!
//! The types are a crate of their own, with no code of either side,
//! because the two sides are crates of their own: a crate that writes
//! compressed streams and must decode none -- the Archive Manager's engine
//! (decision 0114 as amended 2026-12-20) -- depends on the encoder and can
//! name no decoder, and a decoder of its own set of names would be the
//! second vocabulary R1 removes.
//!
//! A setting is what the stream is written with; a reader of a stream
//! reads it whatever it was written with, so that a decoder given a type
//! reads every stream of its method. [`Default`] is the method's own
//! library's default, what a reader that names no setting names.
//!
//! ```
//! use atomos_archive_methods::Plain;
//!
//! // The one method every build holds: the bytes as they are, which a
//! // writer and a reader name alike, with no setting to differ by.
//! let method = Plain;
//! assert_eq!(method, Plain::default());
//! ```

#![forbid(unsafe_code)]

/// Not compressed: the bytes as they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Plain;

/// gzip (RFC 1952), by zlib, at a level of 0 to 9.
#[cfg(feature = "deflate")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Gzip(pub u32);

/// zlib (RFC 1950), by zlib, at a level of 0 to 9.
#[cfg(feature = "deflate")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Zlib(pub u32);

/// Raw deflate (RFC 1951), as ZIP's method 8 and PNG's and PDF's streams
/// hold it within their own framing, by zlib, at a level of 0 to 9.
#[cfg(feature = "deflate")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deflate(pub u32);

/// bzip2, by libbz2, at a level of 1 to 9.
#[cfg(feature = "bzip2")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bzip2(pub u32);

/// xz (the .xz file format 1.2.1), by liblzma, with its preset, check and
/// dictionary.
#[cfg(feature = "xz")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Xz {
    /// liblzma's preset, 0 to 9.
    pub preset: u32,
    /// The check each block ends with.
    pub check: Check,
    /// The dictionary's size in bytes where it is not the preset's.
    pub dictionary_bytes: Option<u32>,
}

#[cfg(feature = "xz")]
impl Xz {
    /// The stream `xz -<preset>` writes: the preset's dictionary, and a
    /// CRC64 check.
    #[must_use]
    pub const fn preset(preset: u32) -> Self {
        Self {
            preset,
            check: Check::Crc64,
            dictionary_bytes: None,
        }
    }
}

/// The check an xz stream's blocks end with (the .xz file format 1.2.1,
/// section 3.4).
#[cfg(feature = "xz")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Check {
    /// None.
    None,
    /// CRC32, as the kernel's decoder reads a module's (`CONFIG_MODULE_
    /// COMPRESS_XZ`, Kbuild's `xz --check=crc32`).
    Crc32,
    /// CRC64, `xz`'s own.
    Crc64,
    /// SHA-256.
    Sha256,
}

/// The raw LZMA stream of LZMA Utils' `.lzma`, by liblzma, at a preset of
/// 0 to 9.
#[cfg(feature = "xz")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Lzma(pub u32);

/// Zstandard (RFC 8878), by libzstd, at a level of 1 to 19.
#[cfg(feature = "zstd")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Zstd(pub i32);

/// Brotli (RFC 7932), by `brotli`, at a quality of 0 to 11 and a window
/// whose logarithm is 10 to 24.
#[cfg(feature = "brotli")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Brotli {
    /// The quality, 0 to 11.
    pub quality: u32,
    /// The window's logarithm, 10 to 24.
    pub window: u32,
}

/// zlib's default level, 6 (`Z_DEFAULT_COMPRESSION`).
#[cfg(feature = "deflate")]
impl Default for Gzip {
    fn default() -> Self {
        Self(6)
    }
}

/// zlib's default level, 6 (`Z_DEFAULT_COMPRESSION`).
#[cfg(feature = "deflate")]
impl Default for Zlib {
    fn default() -> Self {
        Self(6)
    }
}

/// zlib's default level, 6 (`Z_DEFAULT_COMPRESSION`).
#[cfg(feature = "deflate")]
impl Default for Deflate {
    fn default() -> Self {
        Self(6)
    }
}

/// bzip2's default block size, 900 kB (`bzip2 -9`).
#[cfg(feature = "bzip2")]
impl Default for Bzip2 {
    fn default() -> Self {
        Self(9)
    }
}

/// `xz`'s default, `-6` with a CRC64 check.
#[cfg(feature = "xz")]
impl Default for Xz {
    fn default() -> Self {
        Self::preset(6)
    }
}

/// `lzma`'s default preset, 6.
#[cfg(feature = "xz")]
impl Default for Lzma {
    fn default() -> Self {
        Self(6)
    }
}

/// libzstd's default level, 3 (`ZSTD_CLEVEL_DEFAULT`).
#[cfg(feature = "zstd")]
impl Default for Zstd {
    fn default() -> Self {
        Self(3)
    }
}

/// `brotli`'s default: quality 11 and a window of 2^22 bytes
/// (`BROTLI_DEFAULT_QUALITY`, `BROTLI_DEFAULT_WINDOW`).
#[cfg(feature = "brotli")]
impl Default for Brotli {
    fn default() -> Self {
        Self {
            quality: 11,
            window: 22,
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "xz")]
    use super::{Check, Xz};

    #[test]
    #[cfg(feature = "xz")]
    fn an_xz_preset_is_the_stream_xz_writes_at_it() {
        assert_eq!(
            Xz::preset(9),
            Xz {
                preset: 9,
                check: Check::Crc64,
                dictionary_bytes: None,
            }
        );
        assert_eq!(Xz::default(), Xz::preset(6));
    }

    #[test]
    #[cfg(all(feature = "deflate", feature = "zstd", feature = "bzip2"))]
    fn each_default_is_its_library_s() {
        assert_eq!(super::Gzip::default(), super::Gzip(6));
        assert_eq!(super::Zlib::default(), super::Zlib(6));
        assert_eq!(super::Deflate::default(), super::Deflate(6));
        assert_eq!(super::Bzip2::default(), super::Bzip2(9));
        assert_eq!(super::Zstd::default(), super::Zstd(3));
    }
}
