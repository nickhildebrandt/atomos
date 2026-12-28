// SPDX-License-Identifier: Apache-2.0

//! Each compression a stream is written in -- gzip, zlib and raw deflate,
//! bzip2, xz and lzma, Zstandard, Brotli -- each a feature of its own: every
//! encoder of atomos, and nothing that decodes. The C libraries beneath are
//! the ones atomos links (decision 0039 as amended by decision 0300):
//! zlib's and libbz2's C interfaces built from their Rust ports, zlib-rs and
//! libbz2-rs, liblzma and libzstd; Brotli is encoded by the `brotli` crate
//! (decision 0237).
//!
//! The crates of those libraries each hold a decoder beside their encoder.
//! A crate that writes compressed streams and must decode none -- the
//! Archive Manager's engine, whose archive reader alone decodes, in a
//! confined process of its own (decision 0114 as amended 2026-12-20) --
//! depends on this crate and on none of them, so that it cannot name a
//! decoder: [`Encoder`] is a type of this crate's own, and what it holds
//! of theirs no caller reaches. It is a foundation: the build's cache
//! writes its frames by it, and `atomos-png` deflates a picture's rows by
//! it (decision 0251 as amended 2026-12-28), as that crate inflates them by
//! the one bounded decoder. The decoders are `atomos-archive-decoder`'s
//! alone (C-FORMATS-1).
//!
//! Each format family is a cargo feature, none on by default: `deflate`
//! (gzip, zlib, raw deflate), `bzip2`, `xz` (xz, lzma), `zstd` and `brotli`.
//! A program names the families it writes and links their libraries alone;
//! an [`Encoding`] of a family left off is not there to name, so that a
//! program that writes a family it did not ask for is refused when it is
//! built, never when it runs.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, Write};

/// How a stream is compressed, and how hard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// Not compressed.
    Plain,
    /// gzip (RFC 1952), at a level of 0 to 9 (the feature `deflate`).
    #[cfg(feature = "deflate")]
    Gzip(u32),
    /// zlib (RFC 1950), at a level of 0 to 9 (the feature `deflate`).
    #[cfg(feature = "deflate")]
    Zlib(u32),
    /// Raw deflate (RFC 1951), as ZIP's method 8 and PNG's and PDF's
    /// streams hold it within their own framing, at a level of 0 to 9 (the
    /// feature `deflate`).
    #[cfg(feature = "deflate")]
    Deflate(u32),
    /// bzip2, at a level of 1 to 9 (the feature `bzip2`).
    #[cfg(feature = "bzip2")]
    Bzip2(u32),
    /// xz, with its preset, check and dictionary (the feature `xz`).
    #[cfg(feature = "xz")]
    Xz(Xz),
    /// The raw LZMA stream of `lzma`, at a preset of 0 to 9 (the feature
    /// `xz`).
    #[cfg(feature = "xz")]
    Lzma(u32),
    /// Zstandard, at a level of 1 to 19, a stream of frames (the feature
    /// `zstd`); a frame of a whole buffer is [`zstd_frame`]'s.
    #[cfg(feature = "zstd")]
    Zstd(i32),
    /// Brotli (RFC 7932), at a quality of 0 to 11 and a window whose
    /// logarithm is 10 to 24 (the feature `brotli`).
    #[cfg(feature = "brotli")]
    Brotli {
        /// The quality, 0 to 11.
        quality: u32,
        /// The window's logarithm, 10 to 24.
        window: u32,
    },
}

/// An xz stream's settings (the feature `xz`).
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
/// section 3.4; the feature `xz`).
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

/// A stream being compressed into `W`.
pub struct Encoder<W: Write>(Inner<W>);

/// The encoder of each method.
enum Inner<W: Write> {
    /// Not compressed.
    Plain(W),
    /// gzip.
    #[cfg(feature = "deflate")]
    Gzip(flate2::write::GzEncoder<W>),
    /// zlib.
    #[cfg(feature = "deflate")]
    Zlib(flate2::write::ZlibEncoder<W>),
    /// Raw deflate.
    #[cfg(feature = "deflate")]
    Deflate(flate2::write::DeflateEncoder<W>),
    /// bzip2.
    #[cfg(feature = "bzip2")]
    Bzip2(bzip2::write::BzEncoder<W>),
    /// xz or lzma.
    #[cfg(feature = "xz")]
    Xz(liblzma::write::XzEncoder<W>),
    /// Zstandard.
    #[cfg(feature = "zstd")]
    Zstd(zstd::stream::write::Encoder<'static, W>),
    /// Brotli.
    #[cfg(feature = "brotli")]
    Brotli(Box<brotli::CompressorWriter<W>>),
}

impl<W: Write> Encoder<W> {
    /// An encoder of `encoding` into `writer`.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for a deflate level above 9, a bzip2
    /// level outside 1 to 9, a Brotli quality above 11 or a window outside
    /// 10 to 24, which their libraries meet by aborting or by changing them;
    /// and what the encoder's library says
    /// where it cannot start: a preset or dictionary liblzma does not have,
    /// or a level libzstd refuses.
    #[cfg_attr(
        any(
            feature = "brotli",
            feature = "bzip2",
            feature = "deflate",
            feature = "xz",
            feature = "zstd"
        ),
        expect(
            clippy::disallowed_methods,
            reason = "the libraries' encoders, this crate's alone (C-FORMATS-1): the owner table \
                      grants this file"
        )
    )]
    pub fn new(encoding: Encoding, writer: W) -> Result<Self, io::Error> {
        Ok(Self(match encoding {
            Encoding::Plain => Inner::Plain(writer),
            #[cfg(feature = "deflate")]
            Encoding::Gzip(level) => Inner::Gzip(flate2::write::GzEncoder::new(
                writer,
                flate2::Compression::new(within(level, 0..=9, "gzip")?),
            )),
            #[cfg(feature = "deflate")]
            Encoding::Zlib(level) => Inner::Zlib(flate2::write::ZlibEncoder::new(
                writer,
                flate2::Compression::new(within(level, 0..=9, "zlib")?),
            )),
            #[cfg(feature = "deflate")]
            Encoding::Deflate(level) => Inner::Deflate(flate2::write::DeflateEncoder::new(
                writer,
                flate2::Compression::new(within(level, 0..=9, "deflate")?),
            )),
            #[cfg(feature = "bzip2")]
            Encoding::Bzip2(level) => Inner::Bzip2(bzip2::write::BzEncoder::new(
                writer,
                bzip2::Compression::new(within(level, 1..=9, "bzip2")?),
            )),
            #[cfg(feature = "xz")]
            Encoding::Xz(settings) => Inner::Xz(liblzma::write::XzEncoder::new_stream(
                writer,
                xz_encoder(settings)?,
            )),
            #[cfg(feature = "xz")]
            Encoding::Lzma(preset) => Inner::Xz(liblzma::write::XzEncoder::new_stream(
                writer,
                lzma_encoder(preset)?,
            )),
            #[cfg(feature = "zstd")]
            Encoding::Zstd(level) => Inner::Zstd(zstd::stream::write::Encoder::new(writer, level)?),
            #[cfg(feature = "brotli")]
            Encoding::Brotli { quality, window } => {
                let parameters = brotli::enc::BrotliEncoderParams {
                    quality: i32::try_from(within(quality, 0..=11, "Brotli's quality")?)
                        .unwrap_or_default(),
                    lgwin: i32::try_from(within(window, 10..=24, "Brotli's window")?)
                        .unwrap_or_default(),
                    ..brotli::enc::BrotliEncoderParams::default()
                };
                Inner::Brotli(Box::new(brotli::CompressorWriter::with_params(
                    writer,
                    BROTLI_BUFFER,
                    &parameters,
                )))
            }
        }))
    }

    /// Ends the stream, and returns what it was written into.
    ///
    /// # Errors
    ///
    /// What the encoder says where the stream's end cannot be written.
    pub fn finish(self) -> Result<W, io::Error> {
        match self.0 {
            Inner::Plain(writer) => Ok(writer),
            #[cfg(feature = "deflate")]
            Inner::Gzip(encoder) => encoder.finish(),
            #[cfg(feature = "deflate")]
            Inner::Zlib(encoder) => encoder.finish(),
            #[cfg(feature = "deflate")]
            Inner::Deflate(encoder) => encoder.finish(),
            #[cfg(feature = "bzip2")]
            Inner::Bzip2(encoder) => encoder.finish(),
            #[cfg(feature = "xz")]
            Inner::Xz(encoder) => encoder.finish(),
            #[cfg(feature = "zstd")]
            Inner::Zstd(encoder) => encoder.finish(),
            #[cfg(feature = "brotli")]
            Inner::Brotli(encoder) => encoder.finish(),
        }
    }

    /// Its method's name.
    fn method(&self) -> &'static str {
        match &self.0 {
            Inner::Plain(_) => "plain",
            #[cfg(feature = "deflate")]
            Inner::Gzip(_) => "gzip",
            #[cfg(feature = "deflate")]
            Inner::Zlib(_) => "zlib",
            #[cfg(feature = "deflate")]
            Inner::Deflate(_) => "deflate",
            #[cfg(feature = "bzip2")]
            Inner::Bzip2(_) => "bzip2",
            #[cfg(feature = "xz")]
            Inner::Xz(_) => "xz",
            #[cfg(feature = "zstd")]
            Inner::Zstd(_) => "zstd",
            #[cfg(feature = "brotli")]
            Inner::Brotli(_) => "brotli",
        }
    }
}

/// The buffer the Brotli encoder writes its output through, and the most it
/// is handed at once: the size `brotli`'s own `BrotliCompress` uses for
/// both.
#[cfg(feature = "brotli")]
const BROTLI_BUFFER: usize = 4096;

/// An encoder is said by its method: what it writes into, and the
/// library's state, are its own.
impl<W: Write> fmt::Debug for Encoder<W> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_tuple("Encoder")
            .field(&self.method())
            .finish()
    }
}

impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match &mut self.0 {
            Inner::Plain(writer) => writer.write(bytes),
            #[cfg(feature = "deflate")]
            Inner::Gzip(encoder) => encoder.write(bytes),
            #[cfg(feature = "deflate")]
            Inner::Zlib(encoder) => encoder.write(bytes),
            #[cfg(feature = "deflate")]
            Inner::Deflate(encoder) => encoder.write(bytes),
            #[cfg(feature = "bzip2")]
            Inner::Bzip2(encoder) => encoder.write(bytes),
            #[cfg(feature = "xz")]
            Inner::Xz(encoder) => encoder.write(bytes),
            #[cfg(feature = "zstd")]
            Inner::Zstd(encoder) => encoder.write(bytes),
            // Handed over in pieces of at most 4 KiB, as `brotli`'s own
            // `BrotliCompress` reads a file: the encoder reckons the input's
            // size, which some of its choices follow, by what it holds when
            // it first compresses a block, so that a stream written whole is
            // the bytes `BrotliCompress` makes of it.
            #[cfg(feature = "brotli")]
            Inner::Brotli(encoder) => encoder.write(&bytes[..bytes.len().min(BROTLI_BUFFER)]),
        }
    }

    /// A compressed stream is flushed by its end alone, [`Encoder::finish`]:
    /// a flush in its middle would end a block early, and the raw LZMA
    /// encoder has no flush at all.
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.0 {
            Inner::Plain(writer) => writer.flush(),
            #[cfg(any(
                feature = "brotli",
                feature = "bzip2",
                feature = "deflate",
                feature = "xz",
                feature = "zstd"
            ))]
            _ => Ok(()),
        }
    }
}

/// What `bytes` are as one Zstandard frame at `level`, the frame naming its
/// size: what a block format that compresses each block by itself stores
/// (squashfs). A new compression context for each frame: one kept per
/// thread and used again made an image's blocks no faster (measured
/// 2026-12-27 on a build VM, 200 blocks of 128 KiB of shared libraries at
/// level 15: 2.37 to 2.70 s with a new context each, 2.39 to 2.49 s with
/// one kept; 4 KiB blocks 93 against 95 ms), so the simpler form stands.
///
/// # Errors
///
/// What libzstd says where it cannot take the memory.
#[cfg(feature = "zstd")]
#[expect(
    clippy::disallowed_methods,
    reason = "libzstd's frame of a whole buffer, this crate's alone (C-FORMATS-1): the owner \
              table grants this file"
)]
pub fn zstd_frame(level: i32, bytes: &[u8]) -> Result<Vec<u8>, io::Error> {
    zstd::bulk::compress(bytes, level)
}

/// The version of libzstd that writes [`zstd_frame`]'s frames and
/// [`Encoding::Zstd`]'s streams, as it says it: two encoders of the same
/// version and level write the same bytes.
#[cfg(feature = "zstd")]
#[must_use]
pub fn zstd_version() -> &'static str {
    zstd::zstd_safe::version_string()
}

/// `level`, where `levels` holds it; refused as `method`'s otherwise.
#[cfg_attr(
    not(any(feature = "brotli", feature = "bzip2", feature = "deflate")),
    expect(dead_code, reason = "only the levelled formats' features hold levels")
)]
fn within(
    level: u32,
    levels: std::ops::RangeInclusive<u32>,
    method: &str,
) -> Result<u32, io::Error> {
    if levels.contains(&level) {
        Ok(level)
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{method} has no level {level}"),
        ))
    }
}

/// The xz stream encoder of `settings`.
#[cfg(feature = "xz")]
#[expect(
    clippy::disallowed_methods,
    reason = "liblzma's stream encoders, this crate's alone (C-FORMATS-1): the owner table \
              grants this file"
)]
fn xz_encoder(settings: Xz) -> Result<liblzma::stream::Stream, io::Error> {
    let check = match settings.check {
        Check::None => liblzma::stream::Check::None,
        Check::Crc32 => liblzma::stream::Check::Crc32,
        Check::Crc64 => liblzma::stream::Check::Crc64,
        Check::Sha256 => liblzma::stream::Check::Sha256,
    };
    let Some(dictionary) = settings.dictionary_bytes else {
        return liblzma::stream::Stream::new_easy_encoder(settings.preset, check)
            .map_err(io::Error::from);
    };
    let mut options = liblzma::stream::LzmaOptions::new_preset(settings.preset)?;
    options.dict_size(dictionary);
    let mut filters = liblzma::stream::Filters::new();
    filters.lzma2(&options);
    liblzma::stream::Stream::new_stream_encoder(&filters, check).map_err(io::Error::from)
}

/// The raw LZMA stream's encoder at `preset`.
#[cfg(feature = "xz")]
#[expect(
    clippy::disallowed_methods,
    reason = "liblzma's raw LZMA encoder, this crate's alone (C-FORMATS-1): the owner table \
              grants this file"
)]
fn lzma_encoder(preset: u32) -> Result<liblzma::stream::Stream, io::Error> {
    liblzma::stream::LzmaOptions::new_preset(preset)
        .and_then(|options| liblzma::stream::Stream::new_lzma_encoder(&options))
        .map_err(io::Error::from)
}

#[cfg(test)]
mod tests;
