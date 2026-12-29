// SPDX-License-Identifier: Apache-2.0

//! Each compression a stream is written in, encoded by Debian's library of
//! it ([decision 0039](../../../docs/decisions/0039-linked-against-debian.md)):
//! gzip and zlib's own wrapper (RFC 1950) by zlib, bzip2 by libbz2, xz and
//! lzma by liblzma, Zstandard by libzstd -- the encoders, and nothing that
//! decodes.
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
//! the one bounded decoder.

#![forbid(unsafe_code)]

use std::fmt;
use std::io::{self, Write};

/// How a stream is compressed, and how hard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    /// Not compressed.
    Plain,
    /// gzip, at a level of 0 to 9.
    Gzip(u32),
    /// A deflate stream in zlib's own wrapper (RFC 1950), as a PNG's rows
    /// are compressed, at a level of 0 to 9.
    Zlib(u32),
    /// bzip2, at a level of 1 to 9.
    Bzip2(u32),
    /// xz, at a preset of 0 to 9.
    Xz(u32),
    /// The raw LZMA stream of `lzma`, at a preset of 0 to 9.
    Lzma(u32),
    /// Zstandard, at a level of 1 to 19.
    Zstd(i32),
}

/// A stream being compressed into `W`.
pub struct Encoder<W: Write>(Inner<W>);

/// The encoder of each method.
enum Inner<W: Write> {
    /// Not compressed.
    Plain(W),
    /// gzip.
    Gzip(flate2::write::GzEncoder<W>),
    /// zlib's own wrapper.
    Zlib(flate2::write::ZlibEncoder<W>),
    /// bzip2.
    Bzip2(bzip2::write::BzEncoder<W>),
    /// xz or lzma.
    Xz(liblzma::write::XzEncoder<W>),
    /// Zstandard.
    Zstd(zstd::stream::write::Encoder<'static, W>),
}

impl<W: Write> Encoder<W> {
    /// An encoder of `encoding` into `writer`.
    ///
    /// # Errors
    ///
    /// [`io::ErrorKind::InvalidInput`] for a gzip or zlib level above 9 or a
    /// bzip2 level outside 1 to 9, which their libraries meet by aborting; and
    /// what the encoder's library says where it cannot start: a preset
    /// liblzma does not have, or a level libzstd refuses.
    pub fn new(encoding: Encoding, writer: W) -> Result<Self, io::Error> {
        Ok(Self(match encoding {
            Encoding::Plain => Inner::Plain(writer),
            Encoding::Gzip(level) => Inner::Gzip(flate2::write::GzEncoder::new(
                writer,
                flate2::Compression::new(within(level, 0..=9, "gzip")?),
            )),
            Encoding::Zlib(level) => Inner::Zlib(flate2::write::ZlibEncoder::new(
                writer,
                flate2::Compression::new(within(level, 0..=9, "zlib")?),
            )),
            Encoding::Bzip2(level) => Inner::Bzip2(bzip2::write::BzEncoder::new(
                writer,
                bzip2::Compression::new(within(level, 1..=9, "bzip2")?),
            )),
            Encoding::Xz(preset) => Inner::Xz(liblzma::write::XzEncoder::new_stream(
                writer,
                liblzma::stream::Stream::new_easy_encoder(preset, liblzma::stream::Check::Crc64)
                    .map_err(io::Error::from)?,
            )),
            Encoding::Lzma(preset) => Inner::Xz(liblzma::write::XzEncoder::new_stream(
                writer,
                lzma_encoder(preset)?,
            )),
            Encoding::Zstd(level) => Inner::Zstd(zstd::stream::write::Encoder::new(writer, level)?),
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
            Inner::Gzip(encoder) => encoder.finish(),
            Inner::Zlib(encoder) => encoder.finish(),
            Inner::Bzip2(encoder) => encoder.finish(),
            Inner::Xz(encoder) => encoder.finish(),
            Inner::Zstd(encoder) => encoder.finish(),
        }
    }
}

/// An encoder is said by its method: what it writes into, and the
/// library's state, are its own.
impl<W: Write> fmt::Debug for Encoder<W> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let method = match &self.0 {
            Inner::Plain(_) => "plain",
            Inner::Gzip(_) => "gzip",
            Inner::Zlib(_) => "zlib",
            Inner::Bzip2(_) => "bzip2",
            Inner::Xz(_) => "xz",
            Inner::Zstd(_) => "zstd",
        };
        formatter.debug_tuple("Encoder").field(&method).finish()
    }
}

impl<W: Write> Write for Encoder<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        match &mut self.0 {
            Inner::Plain(writer) => writer.write(bytes),
            Inner::Gzip(encoder) => encoder.write(bytes),
            Inner::Zlib(encoder) => encoder.write(bytes),
            Inner::Bzip2(encoder) => encoder.write(bytes),
            Inner::Xz(encoder) => encoder.write(bytes),
            Inner::Zstd(encoder) => encoder.write(bytes),
        }
    }

    /// A compressed stream is flushed by its end alone, [`Encoder::finish`]:
    /// a flush in its middle would end a block early, and the raw LZMA
    /// encoder has no flush at all.
    fn flush(&mut self) -> io::Result<()> {
        match &mut self.0 {
            Inner::Plain(writer) => writer.flush(),
            Inner::Gzip(_) | Inner::Zlib(_) | Inner::Bzip2(_) | Inner::Xz(_) | Inner::Zstd(_) => {
                Ok(())
            }
        }
    }
}

/// What `bytes` are as one Zstandard frame at `level`, the frame naming its
/// size: what a block format that compresses each block by itself stores
/// -- squashfs's data and metadata blocks, and the runs of a pack the
/// release publishes (decision 0306). Naming the size shrinks the window
/// the frame declares to fit the block, which the kernel's squashfs
/// decompressor, working from a workspace sized for one block, needs
/// (measurement 0003).
///
/// # Errors
///
/// What libzstd says where it cannot take the memory.
pub fn zstd_frame(level: i32, bytes: &[u8]) -> Result<Vec<u8>, io::Error> {
    zstd::bulk::compress(bytes, level)
}

/// The version of libzstd that writes [`zstd_frame`]'s frames and
/// [`Encoding::Zstd`]'s streams, as it says it: two encoders of the same
/// version and level write the same bytes, so a writer of compressed blocks
/// names it beside its level (a pack's header, the cache's key).
#[must_use]
pub fn zstd_version() -> &'static str {
    zstd::zstd_safe::version_string()
}

/// `level`, where `levels` holds it; refused as `method`'s otherwise.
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

/// The raw LZMA stream's encoder at `preset`.
fn lzma_encoder(preset: u32) -> Result<liblzma::stream::Stream, io::Error> {
    liblzma::stream::LzmaOptions::new_preset(preset)
        .and_then(|options| liblzma::stream::Stream::new_lzma_encoder(&options))
        .map_err(io::Error::from)
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};

    use super::{Encoder, Encoding};

    /// What `encoding` makes of `bytes`, flushed halfway.
    fn encoded(encoding: Encoding, bytes: &[u8]) -> Vec<u8> {
        let mut encoder = Encoder::new(encoding, Vec::new()).expect("an encoder");
        let said = format!("{encoder:?}");
        let method = format!("{encoding:?}").to_lowercase();
        // An LZMA stream is liblzma's xz encoder over a raw stream.
        let method = method.replace("lzma", "xz");
        assert!(
            method.starts_with(
                said.trim_start_matches("Encoder(\"")
                    .trim_end_matches("\")")
            ),
            "{said} for {encoding:?}"
        );
        let (first, second) = bytes.split_at(bytes.len() / 2);
        encoder.write_all(first).expect("written");
        encoder.flush().expect("flushed");
        encoder.write_all(second).expect("written");
        encoder.finish().expect("finished")
    }

    #[test]
    fn each_encoding_is_its_method_s_stream_and_decodes_to_what_was_written() {
        let bytes: Vec<u8> = (0..4096_u32)
            .map(|at| u8::try_from(at % 7).unwrap_or(0))
            .collect();
        let decoded = |encoding, decode: &dyn Fn(&[u8]) -> Box<dyn Read + '_>| {
            let stream = encoded(encoding, &bytes);
            let mut back = Vec::new();
            decode(&stream).read_to_end(&mut back).expect("decoded");
            (stream, back)
        };
        let (plain, back) = decoded(Encoding::Plain, &|stream| Box::new(stream));
        assert_eq!(
            (plain.as_slice(), back.as_slice()),
            (bytes.as_slice(), bytes.as_slice())
        );
        let (gzip, back) = decoded(Encoding::Gzip(6), &|stream| {
            Box::new(flate2::read::GzDecoder::new(stream))
        });
        assert_eq!(
            (&gzip[..2], back.as_slice()),
            (&[0x1f, 0x8b][..], bytes.as_slice())
        );
        // zlib's wrapper at its best: the method and window byte, then the
        // level's flags, as a PNG's rows begin (RFC 1950, section 2.2).
        let (zlib, back) = decoded(Encoding::Zlib(9), &|stream| {
            Box::new(flate2::read::ZlibDecoder::new(stream))
        });
        assert_eq!(
            (&zlib[..2], back.as_slice()),
            (&[0x78, 0xda][..], bytes.as_slice())
        );
        let (bzip2, back) = decoded(Encoding::Bzip2(9), &|stream| {
            Box::new(bzip2::read::BzDecoder::new(stream))
        });
        assert_eq!(
            (&bzip2[..3], back.as_slice()),
            (&b"BZh"[..], bytes.as_slice())
        );
        let (xz, back) = decoded(Encoding::Xz(6), &|stream| {
            Box::new(liblzma::read::XzDecoder::new(stream))
        });
        assert_eq!(
            (&xz[..6], back.as_slice()),
            (&b"\xfd7zXZ\0"[..], bytes.as_slice())
        );
        let (lzma, back) = decoded(Encoding::Lzma(6), &|stream| {
            Box::new(liblzma::read::XzDecoder::new_stream(
                stream,
                liblzma::stream::Stream::new_lzma_decoder(u64::MAX).expect("a decoder"),
            ))
        });
        assert_eq!((lzma[0], back.as_slice()), (0x5d, bytes.as_slice()));
        let (zstd, back) = decoded(Encoding::Zstd(9), &|stream| {
            Box::new(zstd::stream::read::Decoder::new(stream).expect("a decoder"))
        });
        assert_eq!(
            (&zstd[..4], back.as_slice()),
            (&[0x28, 0xb5, 0x2f, 0xfd][..], bytes.as_slice())
        );
    }

    /// Requirement: a block is one Zstandard frame of a single segment
    /// that names its size -- its window no larger than its content, the
    /// form a pack's reader and a kernel's squashfs take -- the same bytes
    /// each time, at every level in turn, and its library's version is
    /// said. Technique: equivalence partitioning of the size field's widths
    /// (a 64 KiB block, two bytes less 256; 200,000 bytes, four), and round
    /// trip. Oracle: RFC 8878 section 3.1.1.1 and libzstd's decoder.
    #[test]
    fn a_zstandard_frame_is_one_segment_naming_its_size_at_every_level_in_turn() {
        use super::{zstd_frame, zstd_version};
        let bytes: Vec<u8> = (0..200_000_u32)
            .map(|at| u8::try_from(at % 251).expect("below 251"))
            .collect();
        for level in [15, 19, 3, 15, 1] {
            for (length, flag, named) in [
                (65_536, 1, (65_536_u32 - 256).to_le_bytes()[..2].to_vec()),
                (200_000, 2, 200_000_u32.to_le_bytes().to_vec()),
            ] {
                let frame = zstd_frame(level, &bytes[..length]).expect("a frame");
                assert_eq!(&frame[..4], &[0x28, 0xb5, 0x2f, 0xfd]);
                // The descriptor: the size's field's width, the single
                // segment, no dictionary; then the size.
                assert_eq!(
                    (frame[4] >> 6, frame[4] & 0x23),
                    (flag, 0x20),
                    "{level} {length}"
                );
                assert_eq!(&frame[5..5 + named.len()], named.as_slice());
                assert_eq!(zstd_frame(level, &bytes[..length]).expect("again"), frame);
                assert_eq!(
                    zstd::bulk::decompress(&frame, length).expect("decompressed"),
                    &bytes[..length]
                );
            }
        }
        assert_eq!(zstd_version(), zstd::zstd_safe::version_string());
        assert!(zstd_version().starts_with("1."), "{}", zstd_version());
    }

    #[test]
    fn an_encoder_of_a_level_its_method_has_not_is_refused_not_aborted() {
        for (encoding, kind) in [
            (Encoding::Gzip(10), Some(std::io::ErrorKind::InvalidInput)),
            (Encoding::Zlib(10), Some(std::io::ErrorKind::InvalidInput)),
            (Encoding::Bzip2(0), Some(std::io::ErrorKind::InvalidInput)),
            (Encoding::Bzip2(10), Some(std::io::ErrorKind::InvalidInput)),
            (Encoding::Xz(10), None),
            (Encoding::Lzma(99), None),
        ] {
            let refused = Encoder::new(encoding, Vec::new()).expect_err("refused");
            if let Some(kind) = kind {
                assert_eq!(refused.kind(), kind, "{encoding:?}");
            }
        }
        for encoding in [
            Encoding::Gzip(0),
            Encoding::Gzip(9),
            Encoding::Zlib(0),
            Encoding::Zlib(9),
            Encoding::Bzip2(1),
            Encoding::Xz(0),
            Encoding::Xz(9),
        ] {
            assert!(Encoder::new(encoding, Vec::new()).is_ok(), "{encoding:?}");
        }
    }
}
